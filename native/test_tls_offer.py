"""Run with python3 native/test_tls_offer.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new airalpha-tls-offer.*
directory in the project and leaves it there.
"""
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_tls_offer.c", "tls_offer.c", "tls_photo.c",
                              "photo_transfer.c", "transfer.c", "upload_http.c",
                              "upload_reply.c", "negotiation.c", "snapshot.c",
                              "playback.c", "upload.c", "tls_writer.c", "tls_session.c")]

tmp = Path(tempfile.mkdtemp(prefix="airalpha-tls-offer.", dir=HERE.parent))
print(tmp, flush=True)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe = tmp / name
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
                    "-I", SSL / "include", *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe],
                   check=True, timeout=120)
    subprocess.run([exe], check=True, timeout=60)
print("PASS")
