"""Run with python3 native/test_send_photo.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new airalpha-send-photo.*
directory in the project and leaves it there, with the JPEG and the received requests.
"""
import ast
import plistlib
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_send_photo.c", "send_photo.c", "tls_discover.c",
                              "tls_offer.c", "tls_photo.c", "tls_reply.c", "tls_writer.c",
                              "tls_session.c", "photo_transfer.c", "transfer.c",
                              "upload_http.c", "upload_reply.c", "negotiation.c",
                              "snapshot.c", "playback.c", "upload.c")]


def borrow(file, name, **scope):
    """One function from another test. Importing that file would run its whole test."""
    path = HERE / file
    tree = ast.parse(path.read_text())
    tree.body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    exec(compile(tree, path, "exec"), scope)
    return scope[name]


jpeg = borrow("test_tls_transaction.py", "tiny_jpeg")()
check_requests = borrow("test_photo_transfer.py", "check_requests",
                        plistlib=plistlib, JPEG=jpeg, SIZE=len(jpeg))
tmp = Path(tempfile.mkdtemp(prefix="airalpha-send-photo.", dir=HERE.parent))
print(tmp, flush=True)
photo = tmp / "photo.jpg"
photo.write_bytes(jpeg)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe, received = tmp / name, tmp / f"{name}-received"
    received.mkdir()
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
                    "-I", SSL / "include", *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe],
                   check=True, timeout=120)
    subprocess.run([exe, photo, received], check=True, timeout=120)
    for version in ("303", "304"):
        discover, ask, upload = ((received / f"{version}-{part}").read_bytes()
                                 for part in ("discover", "ask", "upload"))
        head, body = discover.split(b"\r\n\r\n", 1)
        assert head.startswith(b"POST /Discover ") and plistlib.loads(body) == {}
        print(f"{version}: ", end="", flush=True)
        check_requests(ask, upload)
print("PASS")
