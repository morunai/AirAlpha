"""Run with python3 native/test_endpoint_connect.py on macOS. No network or device I/O:
the system calls are replaced at compile time, which is checked before anything runs.
Keeps its output in a new airalpha-endpoint-connect.* directory in the project root."""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = Path(tempfile.mkdtemp(prefix="airalpha-endpoint-connect.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD)}
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror"]
CALLS = {"_socket", "_fcntl", "_connect", "_getsockopt", "_getpeername", "_close"}

def run(*args, timeout, **more):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD, **more)

def imports(path):
    out = run("nm", "-u", path, timeout=20, capture_output=True, text=True).stdout
    # Drop suffixes such as $NOCANCEL. They name the same calls.
    return {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}

print("build directory:", BUILD, flush=True)
# The module itself, never linked or run. Also proves that nm would show the calls.
run(*FLAGS, "-O2", "-c", HERE / "endpoint_connect.c", "-o", BUILD / "module.o", timeout=60)
found = imports(BUILD / "module.o")
assert CALLS <= found <= CALLS | {"_aa_endpoint_use", "___error", "_bzero", "_memset",
                                  "_memcpy", "___stack_chk_fail", "___stack_chk_guard"}, found
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    run(*FLAGS, *extra, HERE / "endpoint.c", HERE / "test_endpoint_connect.c",
        "-o", BUILD / name, timeout=60)
    assert not CALLS & imports(BUILD / name), "a real system call is linked"
    run(BUILD / name, timeout=20)
