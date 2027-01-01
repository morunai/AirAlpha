"""Run with python3 native/test_mdns_rx.py on macOS. No network or device I/O.
Keeps its output in a new airalpha-mdns-rx.* directory in the project root.
If the extracted Debian sysroot is there, also compiles for AArch64 Linux, without
linking or running."""
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SYSROOT = HERE.parent / "airalpha-debref-aarch64.RfT5y1eS" / "sysroot"
BUILD = Path(tempfile.mkdtemp(prefix="airalpha-mdns-rx.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh")}
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror"]

def run(*args, timeout):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD)

print("build directory:", BUILD, flush=True)
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    run(*FLAGS, *extra, HERE / "mdns_rx.c", HERE / "test_mdns_rx.c", "-o", BUILD / name, timeout=60)
    run(BUILD / name, timeout=20)
if SYSROOT.is_dir():
    for name in ("mdns_rx", "test_mdns_rx"):
        obj = BUILD / f"{name}.o"
        run(*FLAGS, "-O2", "--target=aarch64-linux-gnu", f"--sysroot={SYSROOT}", "-fPIC",
            "-c", HERE / f"{name}.c", "-o", obj, timeout=60)
        head = obj.read_bytes()[:20]
        assert head[:6] == b"\x7fELF\x02\x01" and head[18:20] == b"\xb7\x00"
    print("PASS AArch64 Linux objects compiled, not linked or run")
else:
    print("SKIP AArch64 Linux: no sysroot")
