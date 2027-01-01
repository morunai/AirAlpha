"""Run with python3 native/test_lwip_mdns_stack.py --lwip-root DIR on macOS, where DIR is an
unpacked upstream lwIP (it has src/core). No network or device I/O.
Compiles the listed lwIP files itself and uses no build file or script of lwIP.
Keeps its output in a new airalpha-lwip-mdns-stack.* directory in the project root."""
import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument("--lwip-root", type=Path, required=True)
LWIP = parser.parse_args().lwip_root.resolve() / "src"
CORE = [LWIP / name for name in """
    core/def.c core/inet_chksum.c core/init.c core/ip.c core/mem.c core/memp.c core/netif.c
    core/pbuf.c core/tcp.c core/tcp_in.c core/tcp_out.c core/timeouts.c core/udp.c
    core/ipv6/ethip6.c core/ipv6/icmp6.c core/ipv6/inet6.c core/ipv6/ip6.c core/ipv6/ip6_addr.c
    core/ipv6/mld6.c core/ipv6/nd6.c netif/ethernet.c
""".split()]
missing = [str(p) for p in CORE if not p.is_file()]
if missing:
    parser.error("not an lwIP source tree, missing: " + " ".join(missing))

BUILD = Path(tempfile.mkdtemp(prefix="airalpha-lwip-mdns-stack.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh")}
for name in ("CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH", "SDKROOT"):
    ENV.pop(name, None)
for name in [n for n in ENV if n.startswith("DYLD_")]:
    del ENV[name]
# Everything the finished program may import, so no socket, file or process function.
ALLOWED = set("""
    ___stack_chk_fail ___stack_chk_guard ___stderrp _exit _fputs _fprintf _fwrite _puts
    _memcmp _memcpy _memmove _memset _bzero _strlen _strncmp _atoi
    ___memcpy_chk ___memmove_chk ___memset_chk dyld_stub_binder
""".split())

def run(*args, timeout, **kw):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=BUILD, **kw)

def output(*args):
    return run(*args, timeout=30, capture_output=True, text=True).stdout

def inspect(program, ubsan):
    """Raises unless the program can only compute and print. Does not run it."""
    for name in output("nm", "-u", program).split():
        assert name in ALLOWED or ubsan and name.startswith("___ubsan_handle_"), name
    libraries = [line.split()[0] for line in output("otool", "-L", program).splitlines()[1:]]
    for path in libraries:
        assert path == "/usr/lib/libSystem.B.dylib" or \
            ubsan and path == "@rpath/libclang_rt.ubsan_osx_dynamic.dylib", path
    code = output("otool", "-tv", program)
    assert "_udp_input:" in code and "_aa_lwip_mdns_start:" in code
    assert not re.search(r"\t(svc|syscall|sysenter|int)\b", code), "direct system call"

# The port's own compiler header refuses every platform but AArch64 glibc. Use a copy with
# only that check removed. lwipopts.h is the project's own file.
port = BUILD / "port" / "arch"
port.mkdir(parents=True)
header, removed = re.subn(r"#if !defined\(__linux__\)[^#]*#error \"this port is only for[^\n]*\n#endif\n",
                          "", (HERE / "lwip_port" / "arch" / "cc.h").read_text())
assert removed == 1, "the platform check of arch/cc.h has changed"
(port / "cc.h").write_text(header)

INCLUDES = ["-I", BUILD / "port", "-I", HERE / "lwip_port", "-isystem", LWIP / "include"]
OWN = [HERE / name for name in ("lwip_mdns.c", "mdns_input.c", "link_search.c", "discovery.c",
                                "test_lwip_mdns_stack.c")]
print("build directory:", BUILD, flush=True)
programs = []
for name, extra in (("plain", ["-O2"]),
                    ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                               "-fstack-protector-all"])):
    objects = []
    for source in CORE + OWN:
        objects.append(BUILD / f"{name}-{source.stem}.o")
        warnings = ["-Wall", "-Wextra", "-Werror"] if source in OWN else ["-w"]
        run("clang", "-std=c11", *warnings, *extra, *INCLUDES, "-c", source, "-o", objects[-1],
            timeout=60)
    programs.append(BUILD / name)
    run("clang", *extra, *objects, "-o", programs[-1], timeout=60)
    inspect(programs[-1], name == "ubsan")
    print(name, "built and inspected", flush=True)
for program in programs:
    print(program.name, flush=True)
    run(program, timeout=20)
