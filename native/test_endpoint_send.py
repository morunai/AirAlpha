"""Run with python3 native/test_endpoint_send.py on macOS with Homebrew openssl@3.

Real TLS over anonymous in-process socket pairs only, no network or device I/O. That no
test binary imports a call that could open or address a network socket is checked before
it runs. Builds in a new airalpha-endpoint-send.* directory in the project root and leaves
it there, with the JPEG and the received requests. An argument, plain or UBSan, runs only
that build, so that both can run at once.
"""
import ast
import hashlib
import os
import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
# The test includes endpoint_send.c, endpoint_connect.c, endpoint_tls.c and the fixtures.
SOURCES = [HERE / f"{name}.c" for name in (
    "test_endpoint_send", "endpoint", "tls_client", "tls_session", "send_photo",
    "tls_discover", "tls_offer", "tls_photo", "tls_reply", "tls_writer", "photo_transfer",
    "transfer", "upload_http", "upload_reply", "negotiation", "snapshot", "playback",
    "upload")]


def borrow(file, name, **scope):
    """One function or constant from another test, without running that test."""
    path = HERE / file
    tree = ast.parse(path.read_text())
    tree.body = [n for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name == name
                 or isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == name]
    exec(compile(tree, path, "exec"), scope)
    return scope[name]


FORBIDDEN = borrow("test_endpoint_tls_openssl.py", "FORBIDDEN")
# More than the socket buffers hold. Only the markers are real, nothing decodes it.
jpeg = b"\xff\xd8" + hashlib.shake_256(b"airalpha").digest(300_001) + b"\xff\xd9"
check_requests = borrow("test_photo_transfer.py", "check_requests",
                        plistlib=plistlib, JPEG=jpeg, SIZE=len(jpeg))

tmp = Path(tempfile.mkdtemp(prefix="airalpha-endpoint-send.", dir=HERE.parent))
# Scribbling makes any use of freed memory, e.g. of the first SSL's name, fail.
ENV = {**os.environ, "TMPDIR": str(tmp), "MallocScribble": "1"}


def run(*args, timeout, **more):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=tmp, **more)


print(tmp, flush=True)
photo = tmp / "photo.jpg"
photo.write_bytes(jpeg)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    if sys.argv[1:] and name not in sys.argv[1:]:
        continue
    print(name, flush=True)
    exe, received = tmp / name, tmp / f"{name}-received"
    received.mkdir()
    run("clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
        "-Wl,-e,_endpoint_send_main", "-I", SSL / "include", *SOURCES,
        SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe, timeout=120)
    out = run("nm", "-u", exe, timeout=20, capture_output=True, text=True).stdout
    # Drop suffixes such as $NOCANCEL. They name the same calls.
    found = {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}
    assert {"_socketpair", "_SSL_do_handshake"} <= found, found
    assert not found & FORBIDDEN, found & FORBIDDEN
    run(exe, photo, received, timeout=60)
    for version in ("303", "304", "303-two", "304-two"):
        discover, ask, upload = ((received / f"{version}-{part}").read_bytes()
                                 for part in ("discover", "ask", "upload"))
        head, body = discover.split(b"\r\n\r\n", 1)
        assert head.startswith(b"POST /Discover ") and plistlib.loads(body) == {}
        print(f"{version}: ", end="", flush=True)
        check_requests(ask, upload)
print("PASS")
