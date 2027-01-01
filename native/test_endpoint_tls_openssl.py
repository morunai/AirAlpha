"""Run with python3 native/test_endpoint_tls_openssl.py on macOS with Homebrew openssl@3.

Real TLS over anonymous in-process socket pairs only, no network or device I/O. That no
test binary imports a call that could open or address a network socket is checked before
it runs. Builds in a new airalpha-endpoint-tls-openssl.* directory in the project root and
leaves it there.
"""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
# The test includes endpoint_connect.c, endpoint_tls.c and test_tls_fd.c.
SOURCES = [HERE / f for f in ("test_endpoint_tls_openssl.c", "endpoint.c", "tls_client.c",
                              "tls_session.c")]
FORBIDDEN = {"_socket", "_connect", "_connectx", "_bind", "_listen", "_accept", "_sendto",
             "_sendmsg", "_getaddrinfo", "_gethostbyname", "_BIO_socket", "_BIO_connect",
             "_BIO_listen", "_BIO_bind", "_BIO_s_connect", "_BIO_s_accept", "_BIO_s_datagram",
             "_BIO_new_connect", "_BIO_new_accept", "_BIO_new_ssl_connect", "_BIO_lookup",
             "_BIO_lookup_ex"}

tmp = Path(tempfile.mkdtemp(prefix="airalpha-endpoint-tls-openssl.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(tmp)}


def run(*args, timeout, **more):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=tmp, **more)


print(tmp, flush=True)
for name, extra in (("plain", []), ("UBSan", ["-fsanitize=undefined",
                                            "-fno-sanitize-recover=all"])):
    print(name, flush=True)
    exe = tmp / name
    run("clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", *extra,
        "-I", SSL / "include", *SOURCES,
        SSL / "lib/libssl.dylib", SSL / "lib/libcrypto.dylib", "-o", exe, timeout=120)
    out = run("nm", "-u", exe, timeout=20, capture_output=True, text=True).stdout
    # Drop suffixes such as $NOCANCEL. They name the same calls.
    found = {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}
    assert {"_socketpair", "_SSL_do_handshake"} <= found, found
    assert not found & FORBIDDEN, found & FORBIDDEN
    run(exe, timeout=60)
