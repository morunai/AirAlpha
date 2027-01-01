"""Run with python3 native/test_tls_client.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new
airalpha-tls-client.* directory in the project and leaves it there.
"""
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
# test_tls_client.c includes tls_client.c.
SOURCES = [HERE / f for f in ("test_tls_client.c", "tls_session.c")]

tmp = Path(tempfile.mkdtemp(prefix="airalpha-tls-client.", dir=HERE.parent))
print(tmp, flush=True)
flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-I", SSL / "include"]
subprocess.run([*flags, "-c", HERE / "tls_client.c", "-o", tmp / "tls_client.o"],
               check=True, timeout=120)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe = tmp / name
    subprocess.run([*flags, *extra, *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe],
                   check=True, timeout=120)
    subprocess.run([exe], check=True, timeout=60)
