"""Run with python3 native/test_send_wait.py on macOS with Homebrew openssl@3, of which
only the headers are used. Anonymous pipes only, no network or device I/O.
Keeps its output in a new airalpha-send-wait.* directory in the project root."""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = Path(tempfile.mkdtemp(prefix="airalpha-send-wait.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh")}
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", HERE,
         "-isystem", "/opt/homebrew/opt/openssl@3/include"]

def run(*args, timeout, **more):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD, **more)

def imports(path):
    out = run("nm", "-u", path, timeout=20, capture_output=True, text=True).stdout
    # Drop suffixes such as $NOCANCEL. They name the same calls.
    return {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}

print("build directory:", BUILD, flush=True)
# The module alone can do nothing to a descriptor but poll it.
run(*FLAGS, "-O2", "-c", HERE / "send_wait.c", "-o", BUILD / "module.o", timeout=60)
found = imports(BUILD / "module.o")
assert {"_poll", "_clock_gettime"} <= found <= {"_poll", "_clock_gettime", "___error",
                                               "___stack_chk_fail", "___stack_chk_guard"}, found
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    run(*FLAGS, *extra, HERE / "test_send_wait.c", "-o", BUILD / name, timeout=60)
    assert not {"_socket", "_socketpair", "_connect"} & imports(BUILD / name)
    run(BUILD / name, timeout=30)
