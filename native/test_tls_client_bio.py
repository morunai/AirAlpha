"""Run with python3 native/test_tls_client_bio.py on macOS with Homebrew openssl@3.

In-memory TLS only, no network or device I/O. Builds in a new
airalpha-tls-client-bio.* directory in the project and leaves it there.
"""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
SOURCES = [HERE / f for f in ("test_tls_client_bio.c", "tls_client.c", "tls_session.c")]

tmp = Path(tempfile.mkdtemp(prefix="airalpha-tls-client-bio.", dir=HERE.parent))
print(tmp, flush=True)
env = {**os.environ, "TMPDIR": str(tmp)}
flags = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-I", SSL / "include"]
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe = tmp / name
    subprocess.run([*flags, *extra, *SOURCES,
                    SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe],
                   check=True, timeout=120, env=env)
    subprocess.run([exe], check=True, timeout=60, env=env)
