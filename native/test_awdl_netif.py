"""Tests awdl_netif.c and the awdl crate with real lwIP, on macOS:

    python3 native/test_awdl_netif.py --lwip-root LWIP --owly-root OWLY [--build plain|ubsan] [CASE ...]

LWIP is an unpacked lwIP source tree. OWLY is a git clone of https://github.com/t4t5/owly that
contains the commit pinned in awdl/Cargo.lock. Cargo is offline and takes that commit from the
clone, whatever is checked out there. Needs a Rust toolchain, 1.88 or later.

No network, radio or device I/O: two processes exchange frames over an anonymous socketpair,
on a virtual clock. Keeps its output in a new airalpha-awdl-netif.* directory in the project
root. NOT the AArch64 Linux build.

test_awdl_send.py imports main from here.
"""
import argparse
import os
import re
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = """core/def core/inet_chksum core/init core/ip core/mem core/memp core/netif core/pbuf
    core/tcp core/tcp_in core/tcp_out core/timeouts core/udp core/ipv6/ethip6 core/ipv6/icmp6
    core/ipv6/inet6 core/ipv6/ip6 core/ipv6/ip6_addr core/ipv6/mld6 core/ipv6/nd6
    netif/ethernet""".split()
MODULES = "awdl_netif lwip_mdns mdns_input link_search discovery".split()
# Everything the finished program may import: no socket but the socketpair, and no clock.
ALLOWED = set("""
    ___stack_chk_fail ___stack_chk_guard ___stderrp ___stdoutp _abort _exit _fputs _fprintf
    _fwrite _printf _puts _putchar _setvbuf _malloc _free _memcmp _memcpy _memmove _memset
    _bzero _strlen _strcmp _strncmp _atoi ___memcpy_chk ___memmove_chk ___memset_chk
    ___chkstk_darwin _socketpair _fork _waitpid _read _write _close dyld_stub_binder
    """.split())
# UBSan does not cover Rust, which checks integer overflow in that build instead.
BUILDS = {"plain": ["-O2"],
          "ubsan": ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    "-fstack-protector-all"]}


def main(doc, name, modules, cases, forbidden=None, ssl=None, arguments=lambda tmp: [],
         verify=lambda *_: None, options_change=()):
    """Builds native/test_NAME.c with modules, and runs its cases, all in parallel.

    forbidden: what the program may not import, instead of ALLOWED. ssl: OpenSSL 3 to compile and link with.
    arguments(tmp) gives further arguments for a case, verify(directory, case) checks files.
    options_change: pairs of text to replace in lwipopts.h.
    """
    parser = argparse.ArgumentParser(description=doc, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lwip-root", type=Path, required=True)
    parser.add_argument("--owly-root", type=Path, required=True)
    parser.add_argument("--build", choices=BUILDS, help="only this build")
    parser.add_argument("case", nargs="*", help="only these cases")
    options = parser.parse_args()
    lwip, owly = options.lwip_root.resolve() / "src", options.owly_root.resolve()
    if not (lwip / "include/lwip").is_dir():
        parser.error("--lwip-root does not contain src/include/lwip")
    if not (owly / ".git").exists():
        parser.error("--owly-root is not a git clone")

    tmp = Path(tempfile.mkdtemp(prefix=f"airalpha-{name.replace('_', '-')}.", dir=HERE.parent))
    env = {**os.environ, "TMPDIR": str(tmp), "TMPPREFIX": str(tmp / "zsh"),
           "MallocScribble": "1", "MallocPreScribble": "1",
           # Cargo writes only here, and its one git dependency comes from the local clone.
           "CARGO_NET_GIT_FETCH_WITH_CLI": "true",
           "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{owly.as_uri()}.insteadOf",
           "GIT_CONFIG_VALUE_0": "https://github.com/t4t5/owly", "GIT_ALLOW_PROTOCOL": "file"}
    for variable in ("CPATH", "C_INCLUDE_PATH", "LIBRARY_PATH", "SDKROOT", "RUSTFLAGS",
                     "CARGO_BUILD_TARGET", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(variable, None)

    def run(*args, timeout=120, cwd=tmp, more={}, **options):
        return subprocess.run(args, check=True, timeout=timeout, env={**env, **more}, cwd=cwd,
                              **options)

    print("build directory:", tmp, flush=True)
    # arch/cc.h refuses every platform but AArch64 glibc. Use a copy without only that check.
    header, removed = re.subn(
        r"#if !defined\(__linux__\)[^#]*#error \"this port is only for[^\n]*\n#endif\n",
        "", (HERE / "lwip_port/arch/cc.h").read_text())
    assert removed == 1, "the platform check of arch/cc.h has changed"
    (tmp / "port/arch").mkdir(parents=True)
    (tmp / "port/arch/cc.h").write_text(header)
    if options_change:
        text = (HERE / "lwip_port/lwipopts.h").read_text()
        for old, new in options_change:
            assert text.count(old) == 1, old
            text = text.replace(old, new)
        (tmp / "port/lwipopts.h").write_text(text)
    more = arguments(tmp)

    def build(kind):
        checks = "true" if kind == "ubsan" else "false"
        run("cargo", "build", "--quiet", "--locked", "--release", "--manifest-path",
            HERE / "awdl/Cargo.toml", "--target-dir", tmp / f"rust-{kind}", timeout=300,
            more={"CARGO_HOME": str(tmp / f"cargo-{kind}"),
                  "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS": checks,
                  "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS": checks})
        objects, program = tmp / kind, tmp / f"{kind}-test"
        objects.mkdir()
        flags = ["clang", "-std=c11", *BUILDS[kind], "-I", tmp / "port", "-I", HERE / "lwip_port",
                 "-I", HERE, "-isystem", lwip / "include", "-c"]
        run(*flags, "-w", *(lwip / f"{c}.c" for c in CORE), cwd=objects)
        run(*flags, "-Wall", "-Wextra", "-Werror", *(["-I", ssl / "include"] if ssl else []),
            *(HERE / f"{m}.c" for m in [f"test_{name}", *modules]), cwd=objects)
        run("clang", *BUILDS[kind], *sorted(objects.glob("*.o")),
            tmp / f"rust-{kind}/release/libairalpha_awdl.a",
            *([ssl / "lib/libssl.dylib", ssl / "lib/libcrypto.dylib"] if ssl else []),
            "-Wl,-dead_strip", "-o", program)
        listing = run("nm", "-u", program, capture_output=True, text=True).stdout
        imports = {line.split()[-1].split("$")[0] for line in listing.splitlines() if line.strip()}
        wrong = imports & forbidden if forbidden else {
            i for i in imports - ALLOWED
            if not (kind == "ubsan" and i.startswith("___ubsan_handle_"))}
        assert not wrong, wrong
        return [(kind, program, case) for case in options.case or cases]

    def play(job):
        kind, program, case = job
        cwd = tmp / f"{kind}-{case}"
        cwd.mkdir()
        try:
            done = subprocess.run([program, *case.split(":"), *more], timeout=150, env=env, cwd=cwd,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            code, text = done.returncode, done.stdout
            if not code:
                verify(cwd, case)
        except subprocess.TimeoutExpired:
            code, text = "timeout", ""
        except (AssertionError, OSError, ValueError) as error:
            code, text = f"wrong files: {error!r:.200}", ""
        print(f"{kind} {case}: {'ok' if code == 0 else f'FAILED ({code})'} ", text.rstrip(),
              flush=True)
        return None if code == 0 else f"{kind} {case}"

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = sum(pool.map(build, [k for k in BUILDS if options.build in (None, k)]), [])
        failed = [f for f in pool.map(play, jobs) if f]
    if failed:
        raise SystemExit("FAILED: " + ", ".join(failed))
    print("PASS")


if __name__ == "__main__":
    main(__doc__, "awdl_netif", MODULES, ["edges", "transfer", "shared", "linkloss", "pause"])
