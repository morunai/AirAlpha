"""Run with python3 native/test_endpoint_tls.py on macOS with Homebrew openssl@3.

Only OpenSSL's headers are used. No network or device I/O: system calls and aa_tls_client_*
are replaced at compile time, which is checked before anything runs. Keeps its output in a
new airalpha-endpoint-tls.* directory in the project root."""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = Path(tempfile.mkdtemp(prefix="airalpha-endpoint-tls.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD)}
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror",
         "-I", "/opt/homebrew/opt/openssl@3/include"]
RUNTIME = {"_bzero", "_memset", "_memcpy", "___stack_chk_fail", "___stack_chk_guard",
           "___chkstk_darwin"}
MODULE = {"_aa_connect_start", "_aa_connect_step", "_aa_connect_cancel", "_aa_endpoint_use",
          "_aa_tls_client_new", "_aa_tls_client_handshake", "_aa_tls_client_free", "_close"}
# All that a test binary may import, besides the UBSan runtime.
HARMLESS = RUNTIME | {"___error", "___stderrp", "_exit", "_fprintf", "_fwrite", "_memcmp",
                      "_puts", "dyld_stub_binder"}

def run(*args, timeout, **more):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD, **more)

def imports(path):
    out = run("nm", "-u", path, timeout=20, capture_output=True, text=True).stdout
    # Drop suffixes such as $NOCANCEL. They name the same calls.
    return {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}

print("build directory:", BUILD, flush=True)
# The module itself, never linked or run. Also proves that nm would show the calls.
run(*FLAGS, "-O2", "-c", HERE / "endpoint_tls.c", "-o", BUILD / "module.o", timeout=60)
found = imports(BUILD / "module.o")
assert MODULE <= found <= MODULE | RUNTIME, found
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    run(*FLAGS, *extra, HERE / "endpoint.c", HERE / "test_endpoint_tls.c",
        "-o", BUILD / name, timeout=60)
    found = {s for s in imports(BUILD / name) if not s.startswith("___ubsan_")}
    assert found <= HARMLESS, found - HARMLESS
    run(BUILD / name, timeout=20)
