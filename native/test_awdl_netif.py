"""Tests awdl_netif.c and the awdl crate with real lwIP, on macOS:

    python3 native/test_awdl_netif.py --lwip-root LWIP --owly-root OWLY

LWIP is an unpacked lwIP source tree. OWLY is a git clone of https://github.com/t4t5/owly that
contains the commit pinned in awdl/Cargo.lock. Cargo is offline and takes that commit from the
clone, whatever is checked out there. Needs a Rust toolchain, 1.88 or later.

No network, radio or device I/O: two processes exchange frames over an anonymous socketpair,
on a virtual clock. Keeps its output in a new airalpha-awdl-netif.* directory in the project
root. NOT the AArch64 Linux build.
"""
import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--lwip-root", type=Path, required=True)
parser.add_argument("--owly-root", type=Path, required=True)
options = parser.parse_args()
LWIP = options.lwip_root.resolve() / "src"
OWLY = options.owly_root.resolve()
if not (LWIP / "include/lwip").is_dir():
    parser.error("--lwip-root does not contain src/include/lwip")
if not (OWLY / ".git").exists():
    parser.error("--owly-root is not a git clone")

CORE = [LWIP / f"{name}.c" for name in """
    core/def core/inet_chksum core/init core/ip core/mem core/memp core/netif core/pbuf
    core/tcp core/tcp_in core/tcp_out core/timeouts core/udp core/ipv6/ethip6 core/ipv6/icmp6
    core/ipv6/inet6 core/ipv6/ip6 core/ipv6/ip6_addr core/ipv6/mld6 core/ipv6/nd6
    netif/ethernet""".split()]
OWN = [HERE / name for name in ("awdl_netif.c", "lwip_mdns.c", "mdns_input.c", "link_search.c",
                                "discovery.c", "test_awdl_netif.c")]
# Everything the finished program may import: no socket but the socketpair, and no clock.
ALLOWED = set("""
    ___stack_chk_fail ___stack_chk_guard ___stderrp ___stdoutp _abort _exit _fputs _fprintf
    _fwrite _printf _puts _putchar _setvbuf _malloc _free _memcmp _memcpy _memmove _memset
    _bzero _strlen _strcmp _strncmp _atoi ___memcpy_chk ___memmove_chk ___memset_chk
    ___chkstk_darwin _socketpair _fork _waitpid _read _write _close dyld_stub_binder
    """.split())

BUILD = Path(tempfile.mkdtemp(prefix="airalpha-awdl-netif.", dir=HERE.parent))
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh"),
       "MallocScribble": "1", "MallocPreScribble": "1",
       # Cargo writes only here, and its one git dependency comes from the local clone.
       "CARGO_HOME": str(BUILD / "cargo"), "CARGO_NET_GIT_FETCH_WITH_CLI": "true",
       "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{OWLY.as_uri()}.insteadOf",
       "GIT_CONFIG_VALUE_0": "https://github.com/t4t5/owly", "GIT_ALLOW_PROTOCOL": "file"}
for name in ("CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH", "SDKROOT", "RUSTFLAGS",
             "CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS"):
    ENV.pop(name, None)


def run(*args, timeout, **more):
    return subprocess.run(args, check=True, timeout=timeout, env={**ENV, **more.pop("env", {})},
                          cwd=BUILD, **more)


print("build directory:", BUILD, flush=True)
# arch/cc.h refuses every platform but AArch64 glibc. Use a copy without only that check.
header, removed = re.subn(r"#if !defined\(__linux__\)[^#]*#error \"this port is only for[^\n]*\n#endif\n",
                          "", (HERE / "lwip_port/arch/cc.h").read_text())
assert removed == 1, "the platform check of arch/cc.h has changed"
(BUILD / "port/arch").mkdir(parents=True)
(BUILD / "port/arch/cc.h").write_text(header)
INCLUDES = ["-I", BUILD / "port", "-I", HERE / "lwip_port", "-I", HERE, "-isystem", LWIP / "include"]

failed = []
for name, extra, checks in (
        ("plain", ["-O2"], "false"),
        # UBSan does not cover Rust, which checks integer overflow in this build instead.
        ("ubsan", ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                   "-fstack-protector-all"], "true")):
    run("cargo", "build", "--quiet", "--locked", "--release",
        "--manifest-path", HERE / "awdl/Cargo.toml", "--target-dir", BUILD / f"rust-{name}", timeout=300,
        env={"CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS": checks,
             "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS": checks})
    objects = []
    for source in CORE + OWN:
        objects.append(BUILD / f"{name}-{source.stem}.o")
        warnings = ["-Wall", "-Wextra", "-Werror"] if source in OWN else ["-w"]
        run("clang", "-std=c11", *warnings, *extra, *INCLUDES, "-c", source, "-o", objects[-1],
            timeout=60)
    program = BUILD / name
    run("clang", *extra, *objects, BUILD / f"rust-{name}/release/libairalpha_awdl.a",
        "-Wl,-dead_strip", "-o", program, timeout=60)
    listing = run("nm", "-u", program, timeout=20, capture_output=True, text=True).stdout
    imports = {line.split()[-1].split("$")[0] for line in listing.splitlines() if line.strip()}
    extra_imports = {i for i in imports - ALLOWED
                     if not (name == "ubsan" and i.startswith("___ubsan_handle_"))}
    assert not extra_imports, extra_imports
    for case in ("edges", "transfer", "shared", "linkloss"):
        try:
            code = subprocess.run([program, case], timeout=120, env=ENV, cwd=BUILD).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        print(f"{name} {case}: {'ok' if code == 0 else f'FAILED ({code})'}", flush=True)
        if code:
            failed.append(f"{name} {case}")
if failed:
    raise SystemExit("FAILED: " + ", ".join(failed))
print("PASS")
