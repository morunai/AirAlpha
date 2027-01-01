"""Run with python3 native/test_mdns_input.py on macOS. No network or device I/O.
Keeps its output in a new airalpha-mdns-input.* directory in the project root."""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = Path(tempfile.mkdtemp(prefix="airalpha-mdns-input.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh")}
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror"]

def run(*args, timeout):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD)

print("build directory:", BUILD, flush=True)
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    run(*FLAGS, *extra, HERE / "mdns_input.c", HERE / "link_search.c", HERE / "discovery.c",
        HERE / "test_mdns_input.c", "-o", BUILD / name, timeout=60)
    run(BUILD / name, timeout=20)
# Freestanding and without a sysroot, so a system header would fail here.
obj = BUILD / "mdns_input.o"
run(*FLAGS, "-O2", "--target=aarch64-linux-gnu", "-ffreestanding", "-fPIC",
    "-c", HERE / "mdns_input.c", "-o", obj, timeout=60)
head = obj.read_bytes()[:20]
assert head[:6] == b"\x7fELF\x02\x01" and head[18:20] == b"\xb7\x00"
print("PASS AArch64 ELF object compiled, not linked or run")
