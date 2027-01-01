"""Run with python3 native/test_tls_photo.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new airalpha-tlsphoto.*
directory in the project and leaves it there, with the requests the peer received.
"""
import ast
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_tls_photo.c", "tls_photo.c", "photo_transfer.c",
                              "transfer.c", "upload_http.c", "upload_reply.c",
                              "negotiation.c", "snapshot.c", "playback.c", "upload.c",
                              "tls_writer.c", "tls_session.c")]


def load_decoder():
    """check_requests and its constants from test_photo_transfer.py.

    Importing that file would run its whole test, so take only these definitions.
    """
    path = HERE / "test_photo_transfer.py"
    tree = ast.parse(path.read_text())
    wanted = {"SIZE", "JPEG", "check_requests"}
    tree.body = [n for n in tree.body if isinstance(n, ast.Import)
                 or isinstance(n, ast.FunctionDef) and n.name in wanted
                 or isinstance(n, ast.Assign) and n.targets[0].id in wanted]
    scope = {}
    exec(compile(tree, path, "exec"), scope)
    return scope["check_requests"]


check_requests = load_decoder()
tmp = Path(tempfile.mkdtemp(prefix="airalpha-tlsphoto.", dir=HERE.parent))
print(tmp, flush=True)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe, received = tmp / name, tmp / f"{name}-received"
    received.mkdir()
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
                    "-I", SSL / "include", *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe],
                   check=True, timeout=120)
    subprocess.run([exe, received], check=True, timeout=60)
    for version in ("303", "304"):
        print(f"{version}: ", end="", flush=True)
        check_requests((received / f"ask-{version}").read_bytes(),
                       (received / f"upload-{version}").read_bytes())
print("PASS")
