"""Offline tests of lwip_mdns on macOS. No network or device I/O.

Host tests only:
    python3 native/test_lwip_mdns.py
Host tests, then the AArch64 compile check of lwip_mdns.c, which needs both paths:
    python3 native/test_lwip_mdns.py --sysroot SYSROOT --lwip-root LWIP
SYSROOT is an AArch64 Linux sysroot. LWIP is the root of an lwIP source tree, the
directory that contains src/include.

Runs only project code. lwip_mdns.c is compiled for AArch64, never linked or run.
Keeps its output in a new airalpha-lwip-mdns.* directory in the project root."""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

def directory(value):
    if not os.path.isdir(value):
        raise argparse.ArgumentTypeError(f"not a directory: {value!r}")
    return Path(value).resolve() # the compiler runs in another directory

parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--sysroot", type=directory, help="AArch64 Linux sysroot")
parser.add_argument("--lwip-root", type=directory, help="lwIP source root, containing src/include")
options = parser.parse_args()
if (options.sysroot is None) != (options.lwip_root is None):
    parser.error("--sysroot and --lwip-root must be given together")
SYSROOT = options.sysroot
LWIP = options.lwip_root and options.lwip_root / "src" / "include"
if LWIP and not LWIP.is_dir():
    parser.error("--lwip-root does not contain src/include")

BUILD = Path(tempfile.mkdtemp(prefix="airalpha-lwip-mdns.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh")}
for name in ("CPATH", "C_INCLUDE_PATH", "SDKROOT"):
    ENV.pop(name, None)
FLAGS = ["clang", "-std=c11", "-Wall", "-Wextra", "-Werror"]
# Everything lwip_mdns.o may use. Of lwIP only udp_sendto sends.
ALLOWED = set("""
    aa_link_search_current aa_mdns_input_feed aa_query_browse aa_query_resolve
    udp_new udp_recv udp_bind udp_bind_netif udp_remove udp_sendto
    mld6_joingroup_netif mld6_leavegroup_netif netif_get_by_index netif_get_ip6_addr_match
    pbuf_get_contiguous pbuf_alloc pbuf_take pbuf_free ip_data ip6_addr_any memcpy memset
""".split())

def run(*args, timeout, **kw):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD, **kw)

print("build directory:", BUILD, flush=True)
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    print(name, flush=True)
    run(*FLAGS, *extra, HERE / "mdns_input.c", HERE / "link_search.c", HERE / "discovery.c",
        HERE / "test_lwip_mdns.c", "-o", BUILD / name, timeout=60)
    run(BUILD / name, timeout=20)

if SYSROOT is None:
    print("SKIPPED AArch64 compile check: needs --sysroot and --lwip-root")
    raise SystemExit

obj, deps = BUILD / "lwip_mdns.o", BUILD / "lwip_mdns.d"
run(*FLAGS, "-O2", "--target=aarch64-linux-gnu", "-march=armv8-a", f"--sysroot={SYSROOT}", "-fPIC",
    "-I", HERE / "lwip_port", "-isystem", LWIP, "-MD", "-MF", deps,
    "-c", HERE / "lwip_mdns.c", "-o", obj, timeout=60)
head = obj.read_bytes()[:20]
assert head[:6] == b"\x7fELF\x02\x01" and head[18:20] == b"\xb7\x00"
compiler = run("clang", "-print-resource-dir", timeout=20, capture_output=True, text=True).stdout.strip()
for path in deps.read_text().replace("\\\n", " ").split()[1:]:
    assert path.startswith(tuple(f"{d}/" for d in (HERE, LWIP, SYSROOT, compiler))), path
symbols = run("nm", "-u", obj, timeout=20, capture_output=True, text=True).stdout.split()
used = {s for s in symbols if s != "U"}
assert "udp_bind" in used and used <= ALLOWED, sorted(used - ALLOWED)
print("PASS AArch64 ELF object compiled, not linked or run")
