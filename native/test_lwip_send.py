"""Tests lwip_send.c with whole transfers, on macOS with Homebrew openssl@3:

    python3 native/test_lwip_send.py --lwip-root LWIP [--build plain|ubsan] [CASE ...]

Real lwIP TCP and real TLS from the sender to a scripted receiver in another process. The
two exchange frames over one anonymous socketpair: no other socket, network or device.
Options and harness are those of test_lwip_connect.py. Keeps its output, with the photos
and the received requests, in a new airalpha-lwip-send-test.* directory in the project root.
"""
import ast
import hashlib
import plistlib

from test_lwip_connect import HERE, main

# Only the markers are real, nothing decodes it.
JPEG = b"\xff\xd8" + hashlib.shake_256(b"airalpha").digest(3_000_001) + b"\xff\xd9"
MODULES = """lwip_send lwip_connect lwip_stream endpoint link_search discovery tls_client
    tls_session send_photo tls_discover tls_offer tls_photo tls_reply tls_writer photo_transfer
    transfer upload_http upload_reply negotiation snapshot playback upload""".split()


def check_requests():
    """The decoder of test_photo_transfer.py, without running that test."""
    tree = ast.parse((HERE / "test_photo_transfer.py").read_text())
    tree.body = [n for n in tree.body if getattr(n, "name", None) == "check_requests"]
    scope = {"plistlib": plistlib, "JPEG": JPEG, "SIZE": len(JPEG), "print": lambda *_: None}
    exec(compile(tree, "test_photo_transfer.py", "exec"), scope)
    return scope["check_requests"]


def arguments(tmp):
    (tmp / "photo.jpg").write_bytes(JPEG)
    return [tmp / "photo.jpg"]


def verify(directory, case):
    names = sorted(p.name for p in directory.iterdir())
    # Cases that transfer the whole photo leave what the receiver got.
    assert bool(names) == case.startswith("photo-"), names
    if names:
        discover, ask, upload = ((directory / n).read_bytes() for n in ("discover", "ask", "upload"))
        head, body = discover.split(b"\r\n\r\n", 1)
        assert head.startswith(b"POST /Discover ") and plistlib.loads(body) == {}
        check(ask, upload)


if __name__ == "__main__":
    check = check_requests()
    main(__doc__, "lwip_send", MODULES, ["_socketpair"], arguments, verify)
