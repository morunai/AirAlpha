"""Run with python3 native/test_tls_reply.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new airalpha-tls-reply.*
directory in the project and leaves it there.
"""
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_tls_reply.c", "tls_reply.c", "tls_session.c", "upload_reply.c")]
BUILDS = {"plain": [], "UBSan": ["-fsanitize=undefined", "-fno-sanitize-recover=all"]}

tmp = Path(tempfile.mkdtemp(prefix="airalpha-tls-reply.", dir=HERE.parent))
print(tmp, flush=True)

def build_and_run(name):
    exe = tmp / name
    subprocess.run(["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *BUILDS[name],
                    "-I", SSL / "include", *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe], check=True)
    return subprocess.run([exe], check=True, timeout=60, stdout=subprocess.PIPE, text=True).stdout

with ThreadPoolExecutor() as pool:
    for name, output in zip(BUILDS, pool.map(build_and_run, BUILDS)):
        print(name, output, sep="\n", end="")
