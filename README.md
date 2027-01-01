# AirAlpha

AirAlpha explores sending an original JPEG from Sony α6700 playback directly to the built-in AirDrop receiver on an iPhone. The goal is offline transfer without a companion app, a computer or an accessory.

**Status — offline development only.** The library builds for Linux AArch64, including userspace IPv6 (lwIP) and an AWDL node (owly). On a Mac, photo transfer over lwIP and AWDL between two simulated nodes work in separate in-memory tests. There is no radio backend. It has never been run on an α6700 or tested against an iPhone. There is no camera installer or flashable image.

## Current scope

- Select a JPEG through platform callbacks and hold its bytes in a caller-owned buffer.
- Encode and parse AirDrop DNS-SD messages. The codec does not operate a radio.
- Encode discovery and consent requests, bind each offer to a photo and session, and stream a CPIO/DVZIP upload.
- Distinguish an HTTP acknowledgement from rejection or uncertain delivery. An acknowledgement alone cannot confirm that Photos saved the image.

Camera playback bindings, an AWDL transport on the target radio, a Bluetooth wake signal and a compatible camera runtime remain open. Do not install the build output on a camera.

## Build and test on macOS

The current build uses Clang and the macOS command line tools. Run from the repository root with Python 3 installed.

```sh
make -C native BUILD="$PWD/build"
for test in native/test_*.py; do
    case "$test" in native/test_tls_*|native/test_send_photo.py|native/test_verified_source.py) continue ;; esac
    python3 "$test" || exit 1
done
clang -std=c11 -Wall -Wextra -Werror native/discovery.c native/test_discovery.c -o build/test_discovery
./build/test_discovery
```

The archive in `build/libairalpha.a` contains relocatable ARM64 objects. The build checks the object format and lists unresolved runtime symbols. The tests run on the host using local fixtures.

## Optional TLS check on macOS

With Homebrew OpenSSL 3 at `/opt/homebrew/opt/openssl@3`, run the TLS and verified reader checks separately from the portable tests.

```sh
for test in native/test_tls_*.py native/test_send_photo.py native/test_verified_source.py; do python3 "$test" || exit 1; done
```

These tests use temporary certificates with in-memory transports or anonymous local Unix socket pairs. They require no network or camera. Build output stays in local `airalpha-tls*` directories.

For a single JPEG and a preselected, verified peer, [aa_send_photo](native/send_photo.h) coordinates discovery, consent, upload and the final reply. The caller provides the connection, photo snapshot, deadline and cancellation callbacks. A lost acknowledgement leaves delivery uncertain. Never retry automatically.

For lower-level photo uploads, use `aa_tls_photo_send` from `native/tls_photo.h`. It checks consent against the session held by the writer. Passing a separate session and an opaque writer to the generic transfer function can send a photo to the wrong connection.

By default the TLS adapter requires an expected peer identity and a trusted certificate chain. Stock iPhones are not known to present such a certificate. `AA_TLS_ANYONE` in `native/tls_session.h` is an opt-in for AirDrop's Everyone mode. It encrypts the transfer but does not authenticate the receiver, so anyone in radio range could pose as the intended iPhone. The sender must still confirm, the receiver must still accept, and the key must stay the same from discovery to upload. It has been tested only against a local OpenSSL server, never an iPhone. An iPhone that uses another key for its second connection would be refused. The AArch64 archive excludes this adapter.

`native/test_interop_owly.py --owly-root DIR` checks our requests and archive against the independent [owly](https://github.com/t4t5/owly) receiver code. Owly is not included. Passing does not show that an iPhone accepts them.

## References

- [ZV-E10 AirDrop work](https://github.com/nolan2628/ZVE10-Plugin/pull/207) and [standalone client](https://github.com/williamcachamwri/zve10-airdrop)
- [Pilot playback interface](https://github.com/Himpq/Pilot)
- [Apple AirDrop security](https://support.apple.com/guide/security/airdrop-security-sec2261183f4/web)

Independent project. No affiliation with Sony or Apple.
