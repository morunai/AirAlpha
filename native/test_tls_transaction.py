"""Run with python3 native/test_tls_transaction.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new airalpha-tls-transaction.*
directory in the project and leaves it there, with the JPEG and the received requests.
"""
import ast
import plistlib
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_tls_transaction.c", "tls_discover.c", "tls_offer.c",
                              "tls_photo.c", "tls_reply.c", "tls_writer.c", "tls_session.c",
                              "photo_transfer.c", "transfer.c", "upload_http.c",
                              "upload_reply.c", "negotiation.c", "snapshot.c", "playback.c",
                              "upload.c")]


def tiny_jpeg():
    """Baseline JPEG, 8x8 pixels of mid grey: one block with DC 0 and end of block."""
    def segment(marker, data):
        return bytes([0xff, marker]) + (len(data) + 2).to_bytes(2, "big") + data
    one_code = bytes([1] + [0] * 15 + [0])  # the single code "0" means symbol 0
    return (b"\xff\xd8" + segment(0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0")
            + segment(0xdb, b"\0" + b"\x01" * 64)
            + segment(0xc0, bytes([8, 0, 8, 0, 8, 1, 1, 0x11, 0]))
            + segment(0xc4, b"\x00" + one_code) + segment(0xc4, b"\x10" + one_code)
            + segment(0xda, bytes([1, 1, 0, 0, 63, 0])) + b"\x3f" + b"\xff\xd9")


def load_decoder(jpeg):
    """check_requests from test_photo_transfer.py, for this JPEG.

    Importing that file would run its whole test, so take only the function.
    """
    path = HERE / "test_photo_transfer.py"
    tree = ast.parse(path.read_text())
    tree.body = [n for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name == "check_requests"]
    scope = {"plistlib": plistlib, "JPEG": jpeg, "SIZE": len(jpeg)}
    exec(compile(tree, path, "exec"), scope)
    return scope["check_requests"]


tmp = Path(tempfile.mkdtemp(prefix="airalpha-tls-transaction.", dir=HERE.parent))
print(tmp, flush=True)
jpeg, photo = tiny_jpeg(), tmp / "photo.jpg"
photo.write_bytes(jpeg)
# An independent decoder must accept the picture.
bitmap = tmp / "decoded.bmp"
subprocess.run(["/usr/bin/sips", "-s", "format", "bmp", photo, "--out", bitmap],
               check=True, timeout=30, stdout=subprocess.DEVNULL)
pixels = bitmap.read_bytes()
assert pixels[:2] == b"BM" and int.from_bytes(pixels[18:22], "little") == 8
assert abs(int.from_bytes(pixels[22:26], "little", signed=True)) == 8
print(f"JPEG of {len(jpeg)} bytes decodes as 8x8", flush=True)

check_requests = load_decoder(jpeg)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe, received = tmp / name, tmp / f"{name}-received"
    received.mkdir()
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
                    "-I", SSL / "include", *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe],
                   check=True, timeout=120)
    subprocess.run([exe, photo, received], check=True, timeout=60)
    for version in ("303", "304"):
        for flow in ("accepted", "refused"):
            discover, ask, upload = ((received / f"{version}-{flow}-{part}").read_bytes()
                                     for part in ("discover", "ask", "upload"))
            head, body = discover.split(b"\r\n\r\n", 1)
            assert head.startswith(b"POST /Discover ") and plistlib.loads(body) == {}
            if flow == "accepted":
                print(f"{version}: ", end="", flush=True)
                check_requests(ask, upload)
            else:
                assert ask.startswith(b"POST /Ask ") and not upload
                assert jpeg not in discover + ask
                print(f"{version}: PASS refused, 0 bytes after /Ask")
print("PASS")
