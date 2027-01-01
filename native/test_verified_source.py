"""Run with python3 native/test_verified_source.py on macOS with Homebrew openssl@3.

Local files and memory only, no network or device I/O. Builds in a new
airalpha-verified-source.* directory in the project and leaves it there.
"""
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_verified_source.c", "verified_source.c", "playback.c",
                              "upload.c")]
SIZE = 13043180

tmp = Path(tempfile.mkdtemp(prefix="airalpha-verified-source.", dir=HERE.parent))
print(tmp, flush=True)
env = {**os.environ, "TMPDIR": str(tmp)} # compiler intermediates too

# Aperiodic, so that equal blocks or a wrong offset cannot go unnoticed.
jpeg = b"\xff\xd8" + hashlib.shake_256(b"airalpha verified source").digest(SIZE - 2)
photo = tmp / "photo.jpg"
photo.write_bytes(jpeg)

for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe, copy = tmp / name, tmp / (name + ".copy")
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
                    "-DEVP_Digest=test_digest", "-I", SSL / "include", *SOURCES,
                    SSL / "lib/libcrypto.dylib", "-o", exe], check=True, timeout=120, env=env)
    subprocess.run([exe, photo, copy], check=True, timeout=120, env=env)
    assert copy.read_bytes() == jpeg
    print("PASS real file copied through the verified source")
