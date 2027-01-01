"""Tests lwip_stream.c over real lwIP TCP, on macOS with Homebrew openssl@3:

    python3 native/test_lwip_stream.py --lwip-root LWIP [--build plain|ubsan] [CASE ...]

LWIP is the root of an lwIP source tree, the directory that contains src/include. Only its
C files listed below are compiled, with native/lwip_port. Nothing else from there is run.

Memory only, no network or device I/O: two processes exchange frames over anonymous pipes.
That no binary imports a call for sockets or other programs is checked before it runs.
Runs every case, also after a failure, and then exits with 1 if any failed. Keeps its
output in a new airalpha-lwip-stream-test.* directory in the project root.

NOT the AArch64 build: arch/cc.h refuses other platforms, so a copy without only that
check is used here.
"""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SSL = Path("/opt/homebrew/opt/openssl@3")
LWIP_SOURCES = [f"core/{name}.c" for name in (
    "def", "inet_chksum", "init", "ip", "mem", "memp", "netif", "pbuf", "sys", "tcp",
    "tcp_in", "tcp_out", "timeouts", "udp", "ipv6/ethip6", "ipv6/icmp6", "ipv6/inet6",
    "ipv6/ip6", "ipv6/ip6_addr", "ipv6/ip6_frag", "ipv6/mld6", "ipv6/nd6")] + ["netif/ethernet.c"]
SOURCES = [HERE / name for name in (
    "test_lwip_stream.c", "lwip_stream.c", "lwip_port/port.c", "tls_client.c", "tls_session.c")]
BUILDS = {"plain": ["-O2"],
          "ubsan": ["-O1", "-g", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                    "-fstack-protector-all"]}
FORBIDDEN = {f"_{name}" for name in """
    socket socketpair connect connectx bind listen accept send sendto sendmsg recv recvfrom
    recvmsg getaddrinfo gethostbyname syscall ioctl dlopen system popen posix_spawn
    posix_spawnp execl execlp execv execve execvp
    BIO_socket BIO_connect BIO_listen BIO_bind BIO_lookup BIO_lookup_ex BIO_s_connect
    BIO_s_accept BIO_s_datagram BIO_s_socket BIO_new_connect BIO_new_accept
    BIO_new_ssl_connect""".split()}


def directory(value):
    if not (Path(value) / "src" / "include" / "lwip").is_dir():
        raise argparse.ArgumentTypeError("does not contain src/include/lwip")
    return Path(value).resolve()  # the compiler runs in another directory


parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument("--lwip-root", type=directory, required=True, help="lwIP source root")
parser.add_argument("--build", choices=BUILDS, help="only this build")
parser.add_argument("case", nargs="*", help="only these cases")
options = parser.parse_args()
LWIP = options.lwip_root / "src"

BUILD = Path(tempfile.mkdtemp(prefix="airalpha-lwip-stream-test.", dir=HERE.parent))
# Scribbling makes use of freed memory fail, e.g. of a stream after its close.
ENV = {**os.environ, "TMPDIR": str(BUILD), "TMPPREFIX": str(BUILD / "zsh"),
       "MallocScribble": "1", "MallocPreScribble": "1"}
for name in ("CPATH", "C_INCLUDE_PATH"):
    ENV.pop(name, None)


def run(*args, timeout, cwd=BUILD, **more):
    return subprocess.run(args, check=True, timeout=timeout, env=ENV, cwd=cwd, **more)


print("build directory:", BUILD, flush=True)
guard = """#if !defined(__linux__) || !defined(__GLIBC__) || !defined(__aarch64__) || \\
    __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "this port is only for little-endian AArch64 Linux with glibc"
#endif
"""
port = (HERE / "lwip_port/arch/cc.h").read_text()
assert port.count(guard) == 1, "the platform check in arch/cc.h has changed"
(BUILD / "host/arch").mkdir(parents=True)
(BUILD / "host/arch/cc.h").write_text(port.replace(guard, ""))

failed = []
for name, extra in BUILDS.items():
    if options.build not in (None, name):
        continue
    objects = BUILD / name
    objects.mkdir()
    flags = ["clang", "-std=c11", "-Wall", *extra, "-I", BUILD / "host", "-I", HERE / "lwip_port",
             "-I", HERE, "-isystem", LWIP / "include", "-MD", "-c"]
    run(*flags, *(LWIP / source for source in LWIP_SOURCES), cwd=objects, timeout=120)
    run(*flags, "-Wextra", "-Werror", "-I", SSL / "include", *SOURCES, cwd=objects, timeout=120)
    # lwIP itself must have used the project's options and no other copy of lwIP.
    used = (objects / "tcp.d").read_text()
    assert str(HERE / "lwip_port/lwipopts.h").replace(" ", "\\ ") in used
    assert str(BUILD / "host/arch/cc.h").replace(" ", "\\ ") in used
    exe = BUILD / f"{name}-test"
    run("clang", *extra, *sorted(objects.glob("*.o")), SSL / "lib/libssl.dylib",
        SSL / "lib/libcrypto.dylib", "-o", exe, timeout=120)
    out = run("nm", "-u", exe, timeout=20, capture_output=True, text=True).stdout
    # Drop suffixes such as $NOCANCEL. They name the same calls.
    found = {line.split()[-1].split("$")[0] for line in out.splitlines() if line.strip()}
    assert {"_pipe", "_fork", "_SSL_do_handshake"} <= found, found
    assert not found & FORBIDDEN, found & FORBIDDEN
    assert "_clock_gettime" not in found, "the virtual clock is not used"

    known = run(exe, timeout=20, capture_output=True, text=True).stdout.split()
    assert known and set(options.case) <= set(known), known
    for case in options.case or known:
        try:
            code = subprocess.run([exe, case], timeout=120, env=ENV, cwd=BUILD).returncode
        except subprocess.TimeoutExpired:
            code = "timeout"
        print(f"{name} {case}: {'ok' if code == 0 else f'FAILED ({code})'}", flush=True)
        if code:
            failed.append(f"{name} {case}")

if failed:
    raise SystemExit("FAILED: " + ", ".join(failed))
print("PASS")
